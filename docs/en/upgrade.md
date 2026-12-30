# Upgrading

[Bahasa Indonesia](../naik-versi.md) · [Server guide](../../deployment/server/README.en.md) · [Kubernetes guide](../../deployment/kubernetes/README.en.md) · [All changes](../../CHANGELOG.md)

This page explains how to upgrade safely, and what changes in each version. The version you use now: `./aerish status`, or the page
**System** in the Console.

## Before you start

1. Read the [version notes](#version-notes) down to the version you use.
2. Look at the present state. If something has a problem, repair it first:

   ```bash
   ./aerish status
   ```

3. Make sure that there is a copy outside this server. The upgrade makes a backup by itself, but on the same disk. How to do it:
   [Backups](../../deployment/server/README.en.md#backups).
4. Choose a quiet hour. The sites are unreachable for a few seconds.

## One server

Get and check the package of the new version as in [Install](../../deployment/server/README.en.md#from-a-release-package-recommended), then:

```bash
tar -xzf $PACKAGE -C /opt/aerish-waf --strip-components=1
cd /opt/aerish-waf/deployment/server
./aerish upgrade
```

Did you install from source? In `/opt/aerish-waf`: `git fetch --tags`, `git checkout v0.1.0-rc.2`, then `./aerish upgrade` in `deployment/server`. Use the tag of a version, not `main`: `main`
may contain unfinished work.

What you should see at the end: `The new version is running: version 0.1.0-rc.2, sites: ...`. If the new version fails, the old one runs again
by itself, and the reason is on the screen.

## Kubernetes

The gateway pods are replaced one after the other, so visitors are not cut off. First make a backup in the Console (**Backup**), then follow
[Update](../../deployment/kubernetes/README.en.md#7-update) in the Kubernetes guide. Going back: `helm rollback aerish-waf -n aerish-waf`.

## Afterwards

1. `./aerish status` names the new version and no problem.
2. Open one or two sites, and sign in to the application.
3. The page **System** in the Console: nothing under "Settings that do not work as written".
4. The page **Events**, after a few hours: are honest requests refused that were not before? [Make an exception](false-positives.md).

## Going back to the old version

The previous version stays on the server until the next upgrade:

```bash
cd /opt/aerish-waf/deployment/server
sed -i 's/^AERISH_VERSION=.*/AERISH_VERSION=previous/; s/^AERISH_RELEASE=.*/AERISH_RELEASE=/' .env
./aerish start
```

`./aerish status` then says `version previous`. The settings stay as they are now. If they have to go back too, use the backup that the upgrade
made: `./aerish restore backups/<date>`.

You want to try the new version again? `./aerish upgrade`.

## Version notes

### From 0.1.0-rc.1 to 0.1.0-rc.2

`0.1.0-rc.1` is the code on `main` until the end of December 2026, without a package and without a tag. If you installed with `git clone` back
then, this is your version. `./aerish` keeps speaking Indonesian to you; for English, set `AERISH_LANG=en` in `.env`.

**Check before**

| If you have | What changes | What to do |
| --- | --- | --- |
| A PHP application that shows the progress of uploads (`PHP_SESSION_UPLOAD_PROGRESS`) | refused by the patch for CVE-2026-109618 | an [exception](false-positives.md) for rule 10063 |
| An application that sends fields such as `[$in]` or `[$ne]` | refused in every field and cookie | an exception for rule 10044 |
| More than 64 KB of headers, or more than 250 cookies | refused (431, and rule 10000038) | `CLIENT_MAX_HEADER_SIZE`; for the cookies, an exception |
| A small, busy server | requests that could not be inspected in time get 503 and are not passed on | raise `WAF_MEMORY`: [requirements](requirements.md) |
| Long downloads | when the engine is replaced they get 5 seconds, it was 20 | `SHUTDOWN_TIMEOUT_SECONDS` |
| Monitoring that looks for a 404 from a broken site | a site whose settings are refused answers 503, it was 404 | change the monitoring, or use `aerish_sites_unserved` |
| Charts or alerts with the label `clickhouse_latency` | the label is gone | remove it from the chart |
| Scripts for the Console API, while approval by a second person is on | more changes are answered with 202 and wait | the script has to read the status |
| Kubernetes without the address of a registry | pods stop at `ErrImageNeverPull` and no longer try Docker Hub. The controller may use 384 MB, it was 256 | use the chart of the release, or write the address of your registry into the Helm values |
| An application on an address that a cloud uses for its own services (169.254.x.x and a few others) | the engine no longer connects to it, because access keys can be fetched there | if it really is your application: `ALLOWED_PRIVATE_ORIGINS` |
| Queries of your own to the ClickHouse table `waf_latency` | it is no longer filled; response times are in `waf_events` | change the query |
| Sign-in with office accounts that nobody has used yet | only people whose group has a role may sign in | give the groups a role; one that is in use does not change |

**What happens only once**

- The history of the sites moves from one file to one file per site. If you go back as described above, the history is still shown. If you copy
  old files by hand, it is empty until the next upgrade. Nothing is lost.
- With traffic charts: the tables are changed in the background, without losing data. The space it saves is fully there after 30 days.

**If you go back to rc.1**

The old version does not know the new settings and ignores them: the maintenance page, sticky sessions, the check of tokens and others stop
working. One of them is dangerous: your own rules with the action "only record" or "check the browser" are read as **block**. Switch those
rules off first.

**What is new** is in [CHANGELOG.md](../../CHANGELOG.md). All of it is off until you switch it on, except repairs and rules against attacks.
