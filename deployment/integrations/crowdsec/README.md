# CrowdSec and Aerish WAF

[Bahasa Indonesia](#crowdsec-dan-aerish-waf)

[CrowdSec](https://docs.crowdsec.net) reads logs, decides which addresses attack, and can share that with others. Here are two
independent parts:

1. **From CrowdSec to the WAF.** `crowdsec-bridge.js` turns the decisions of your CrowdSec into temporary bans in the Console, and
   takes them back when CrowdSec does.
2. **From the WAF to CrowdSec.** A parser and two scenarios let CrowdSec learn from the attacks that the WAF refused.

## 1. Decisions become bans

You need a CrowdSec with its local API on this server, and a token with the role **operator** (Console, page **Users**).
A token ends after 90 days unless you choose another time when you make it; then the bridge stops adding bans.

Run these commands in this folder, `/opt/aerish-waf/deployment/integrations/crowdsec`:

```bash
sudo cscli bouncers add aerish-waf                        # shows the key once
cp crowdsec-bridge.env.example crowdsec-bridge.env && chmod 600 crowdsec-bridge.env   # fill in both keys
export AERISH_VERSION=$(sed -n 's/^AERISH_VERSION=//p' ../../server/.env | tr -d "'")
docker compose run --rm bridge --once                     # DRY_RUN=true: says what it would do
docker compose up -d                                      # after DRY_RUN=false
docker compose logs -f
```

Without Docker: `aerish-crowdsec.service`. All settings: `node crowdsec-bridge.js --help`.

- **Which decisions:** bans on addresses and ranges, by default only those of your own CrowdSec and of people (`crowdsec,cscli`). The
  community list has thousands of addresses; take it with `CROWDSEC_ORIGINS=crowdsec,cscli,CAPI` and a fitting `MAX_BANS` (at most 5000).
  Decisions about countries or networks (AS) and captchas are counted in the log and ignored.
- **Never banned:** private networks, addresses that a site of the Console lets in or trusts (also at a single path), the servers of your
  applications, Cloudflare, and what `EXEMPT` names. Put a load balancer or CDN of your own with public addresses there too: its health
  checks would be refused. Ranges larger than /16 (IPv6: /32) are refused. Sites from Ingresses in Kubernetes are not in the Console's
  list: put what they trust into `EXEMPT`. An application server that a site names by its
  host name instead of an address is not recognised either: put its address into `EXEMPT`.
- **Bans of people stay as they are.** Whoever lifts a ban of CrowdSec in the Console frees that address until CrowdSec decides anew or this
  program starts again. For good: `cscli decisions delete --ip ADDRESS`.
- **One key for each copy.** CrowdSec tells every key a change only once. A second copy with the same key, also a `--once` beside the running
  one, keeps a change from it for up to an hour.
- **If something is away:** without CrowdSec or without the Console nothing changes, and every ban ends at its time.
- **After an upgrade of Aerish WAF** run the `export` line and `docker compose up -d` again: the bridge uses Node.js from the image of
  the Console.
- **Stop using it:** `docker compose run --rm bridge --clear`, then `docker compose down`.

## 2. Attacks become decisions

```bash
sudo cp parsers/s01-parse/aerish-waf-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo cp scenarios/aerish-waf-*.yaml /etc/crowdsec/scenarios/
sudo cp acquis.d/aerish-waf.yaml /etc/crowdsec/acquis.d/       # installed in another folder? change it in there
sudo systemctl restart crowdsec
sudo cscli explain --file /opt/aerish-waf/deployment/server/data/security-logs/blocked-DATE.jsonl --type aerish-waf
```

`aerish/waf-attacks`: six attacks of one address in a short time. `aerish/waf-probing`: more than ten different forbidden pages. Bans, lists,
rate limits and countries do not count, so nobody stays banned only because he was banned. The security log has no query, no form
and no header. Many equal events are one line with `repeat`, which counts once.

---

# CrowdSec dan Aerish WAF

Ada dua bagian yang berdiri sendiri. `crowdsec-bridge.js` mengubah keputusan CrowdSec Anda menjadi blokir sementara di Console, dan
mencabutnya lagi kalau CrowdSec mencabutnya. Parser dan dua skenario membuat CrowdSec belajar dari serangan yang ditolak WAF.

1. Buat kunci dengan `sudo cscli bouncers add aerish-waf`, dan token dengan peran **operator** di Console, halaman **Pengguna**.
2. Isi `crowdsec-bridge.env` dari contohnya. Biarkan `DRY_RUN=true` dulu dan lihat apa yang akan terjadi, dengan perintah di atas.
3. Ganti menjadi `DRY_RUN=false`, lalu `docker compose up -d`.

Alamat pribadi, alamat yang diizinkan atau dipercaya sebuah situs (juga di satu path saja), server aplikasi Anda, Cloudflare, dan isi `EXEMPT`
tidak pernah diblokir. Load balancer atau CDN Anda sendiri yang beralamat publik juga perlu ditulis di `EXEMPT`,
begitu juga alamat server aplikasi yang di situsnya ditulis dengan nama, bukan alamat. Token berakhir setelah 90 hari kalau tidak dipilih lain.
Sesudah memperbarui Aerish WAF, jalankan lagi baris `export` dan `docker compose up -d`. Blokir buatan orang tidak disentuh. Alamat yang dicabut orang di Console tetap bebas sampai CrowdSec memutuskan lagi atau program ini
dimulai ulang. Kalau CrowdSec atau Console mati, tidak ada yang berubah, dan tiap blokir berakhir pada waktunya. Berhenti memakainya:
`docker compose run --rm bridge --clear`, lalu `docker compose down`.
