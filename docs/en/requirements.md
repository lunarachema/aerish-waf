# What you need

[Bahasa Indonesia](../kebutuhan.md) · [Server guide](../../deployment/server/README.en.md) · [Kubernetes guide](../../deployment/kubernetes/README.en.md)

For most people this is enough: one 64-bit Linux server with Docker, **2 processors, 2 GB of RAM, 10 GB of free disk**, and ports 80 and 443
free. The rest of this page helps you to be sure about the size, and to prepare the other things before the day you install.

## Size of the server

| | Small | Medium | Large |
| --- | --- | --- | --- |
| For example | a few sites of an office or a school | dozens of sites, an online shop | hundreds of sites |
| Requests per second, in the busiest hour | up to 100 | up to 500 | up to 2,000 |
| Processors | 2 | 4 | 8 or more |
| RAM of the server | 2 GB | 4 GB | 8 GB |
| `WAF_MEMORY` in `.env` | `1g` (default) | `2g` | `4g` |
| Free disk | 10 GB | 20 GB | 40 GB |
| With traffic charts | RAM +1 GB | RAM +1 GB | RAM +1 GB, for the disk see below |

One page that somebody opens is usually 20 to 50 requests: the page, its pictures and its scripts. So 500 pupils who open the same page within
one minute are about 300 requests per second.

This table is calculated from the measurements below, with a generous reserve. We have not tested servers of the size "Medium" and "Large"
under full load.

## Where the numbers come from

Everything was measured from 25 to 30 December 2026. **The speed was measured on a laptop** (Apple M5, WAF engine limited to 2 processors) that was
doing other work at the same time. Processors of rented servers are usually slower, so the table above uses about a third of it, or less. There are no
numbers for x86 servers yet.

| One request, level Standard | Time of one processor |
| --- | --- |
| Opening a page or a picture | 0.8 to 1.4 milliseconds |
| Form of 2 KB | 1 to 3 milliseconds |
| JSON of 10 KB | 3.5 to 12 milliseconds |
| JSON of 100 KB | 16 to 33 milliseconds |
| Upload of 1 MB | about 6 milliseconds |
| Site with protection switched off | less than 0.1 milliseconds |

What makes the WAF work hard is **content that has to be inspected**, not the number of visitors. An API with large JSON needs far more processor
than a news site.

| Memory | Used |
| --- | --- |
| WAF engine with 1 site, after the start | about 100 MB |
| 500 sites | about 140 MB |
| 5,000 sites | about 280 MB |
| When busy, in a speed test | 130 to 180 MB; the highest ever seen was 245 MB. Uploads under way add to it |
| One idle WebSocket | about 40 KB |
| Console, when idle | 30 to 60 MB (its limit is 512 MB) |
| ClickHouse, for the charts | its limit is 1 GB; tested with 20 million stored requests |

The limits of the engine follow `WAF_MEMORY`: about 5,200 open connections per GB, and half of it for the content of uploads and forms. A request
over a limit gets the answer 503 and is asked to try again, and a connection over a limit is closed. They are never passed on without inspection.

| Disk | Used |
| --- | --- |
| The package you download | 85 to 100 MB |
| Programs, two versions (the present and the previous one) | about 1.2 GB |
| Security log | at most 2 GB (`SECURITY_LOG_TOTAL_MB`) |
| Automatic copies of the Console | at most 200 MB (`BACKUP_MAX_MB`) |
| The program ClickHouse, when charts are on | about 1 GB |
| Data of the charts, 30 days | 25 to 50 bytes per request: 1 million requests a day become 0.8 to 1.5 GB |
| Building from source | a few GB more. The installer warns below 5 GB |

**Look at your own server** after a few days:

```bash
docker stats --no-stream
df -h /opt/aerish-waf
```

Is the processor of the WAF engine often above 70% in busy hours? Add processors. Is its memory close to the limit, or do visitors get 503? Raise
`WAF_MEMORY`. To measure the speed on your machine: `tests/bench/run.sh` in the source (needs Go).

## Systems that were tried

Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Rocky Linux 9 (all x86_64), and Ubuntu 24.04 on ARM64, installed from source on empty servers
on 26 December 2026. Six of them were virtual machines with 2 or 3 GB of RAM. Installing took 1 to 1.5 minutes, and sites were cut off for 0.9
to 3.6 seconds during an upgrade. Other systems have not been tried.

## Network

| Port | Direction | For |
| --- | --- | --- |
| 80 and 443 | in, from the internet | visitors; port 80 also for Let's Encrypt |
| 22 | in, from you | SSH, which is also the way to the Console |
| 443 | out | Let's Encrypt, lists of attackers, alerts. Installing from a package needs no internet |
| 53 | out | checking the DNS of your sites |
| 465 or 587 | out | only for alerts by e-mail |

- Is there an Nginx or Apache on this server? Move it to another port first.
- **Do not open port 4000 to the internet.** ufw does not close ports that Docker opens. Leave `CONSOLE_BIND` at `127.0.0.1` or a VPN address.
- Your application should only take visits from the WAF server. Otherwise attackers can go around the WAF.

## Write down for each site

- Its domain name, and who can change the DNS. Lower the TTL a day earlier.
- The address of its application: `http` or `https`, host and port.
- Its sign-in page, uploads and API, to try them while the site is in Watch mode.
- The largest upload. The default is 50 MB.
- Certificate: an e-mail address for Let's Encrypt, or your own PEM files. Port 80 is closed, or you need `*.example.com`? Have an API key of your
  DNS provider ready. See [HTTPS](../../deployment/server/README.en.md#https).
- Behind Cloudflare? Read [these three things](../../deployment/server/README.en.md#https) first.

## For the team and for emergencies

- An account for each person, with 2-step verification. Office accounts: the data of OIDC, or the address of the LDAP/AD server.
- Alerts: a mail server (SMTP), or a token for Telegram, Slack, Discord or Teams.
- A place outside the server for [backups](../../deployment/server/README.en.md#backups): an S3 bucket, or another server with SSH.

## Plan for the first day

1. Install, sign in to the Console, change the password.
2. Add one site, and [try it before the DNS moves](../../deployment/server/README.en.md#try-it-before-the-dns-moves).
3. Point the DNS to the server. The site is in Watch mode.
4. Set up backups outside the server.
5. A few days later: look at the Events, [make exceptions](false-positives.md) if needed, then change to Block.

Is there a problem? Point the DNS back to the application, or change the site to **Watch only**.
