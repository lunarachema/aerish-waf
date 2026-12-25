#!/bin/sh
# =============================================================================
# provision-geoip.sh - provision the IP->country dataset the Coraza data plane
#                      needs for GEO blocking (enrich.go's stdlib CSV backend).
# =============================================================================
#
# WHY THIS EXISTS
#   deployment/dev/coraza/enrich.go does per-site geo blocking (geo_block =
#   {mode:block|allow, countries:[...]}). To resolve a client IP -> ISO country
#   it needs an IP->country data source at runtime. Two backends behind one
#   interface (geoDB):
#     (a) a MaxMind .mmdb  at env GEOIP_DB          - PREFERRED, but inert as
#         shipped (enrich.go carries NO maxminddb import; newMMDB returns nil),
#         so today the CSV path below is what actually makes geo work.
#     (b) a stdlib CSV/CIDR file at env GEOIP_CIDR_FILE - 100% stdlib, works now.
#   With NEITHER present, geo blocking is a graceful, logged no-op (VPN/DLP are
#   unaffected). This script provisions (b) so geo can actually block/allow.
#
# EXACT FORMAT enrich.go's cidrCountryDB LOADER EXPECTS (loadCIDRCountryDB)
#   It auto-detects by the first 2 bytes of the file:
#     * gzip magic (0x1f 0x8b)  -> the Console's DELTA-ENCODED gzipped IPv4 CSV
#       (the geoip.js dataset). Each text line is:
#             <startDelta>,<length>,<CC>
#       decoded as: start = prevEnd + 1 + startDelta ; end = start + length
#       with prevEnd initialised to -1. CC = ISO alpha-2. This is byte-for-byte
#       the format deployment/local/console/geoip.js writes/reads
#       (data/ip-country-ipv4.csv.gz), so Coraza deliberately REUSES the
#       Console's own dataset - copy it verbatim and it loads as-is.
#     * anything else -> a PLAIN text file, one range per line, either:
#             <CIDR>,<CC>        e.g.  8.8.8.0/24,US
#             <CIDR> <CC>        e.g.  8.8.8.0/24 US
#             <start>-<end> <CC> e.g.  8.8.8.0-8.8.8.255 US
#       '#' comments and blank lines ignored. IPv4 only (the fallback resolves
#       IPv4 only; mount a real .mmdb via GEOIP_DB for IPv6 country lookup).
#
#   This script emits the PLAIN format for the MaxMind/DB-IP/offline-sample
#   paths, and COPIES the gzipped delta CSV verbatim for the Console-reuse path.
#   Both are accepted by the same loader.
#
# HONEST CAVEATS
#   * MaxMind GeoLite2 needs a FREE license key (env LICENSE_KEY). Without it we
#     fall back to the DB-IP lite dataset (CC BY 4.0) or the Console's own dataset.
#   * Geo accuracy depends entirely on dataset FRESHNESS. IP->country allocations
#     drift; a stale file mislabels/omits ranges. Re-run this periodically.
#   * The fallback is IPv4-only. IPv6 clients resolve to "unknown" (treated as
#     not-listed: denied under an allow-list, passed under a block-list).
#
# USAGE
#   sh provision-geoip.sh                 # auto: console-reuse -> download -> sample
#   OUT=/data/ip-country-ipv4.csv.gz sh provision-geoip.sh
#   LICENSE_KEY=xxxxxxxx sh provision-geoip.sh    # enable the MaxMind download
#   SOURCE=sample sh provision-geoip.sh   # force a specific source
#
# ENV
#   OUT           output path (default: ./data/ip-country-ipv4.csv.gz, i.e. the
#                 GEOIP_CIDR_FILE the loader reads - alongside the store on /data)
#   SOURCE        auto (default) | console | maxmind | dbip | sample
#   CONSOLE_DB    path to the Console's dataset to copy
#                 (default: ../../local/console/data/ip-country-ipv4.csv.gz)
#   LICENSE_KEY   MaxMind GeoLite2 license key (required for the maxmind source)
#   NO_NETWORK    set to 1 to skip all downloads (offline: console-reuse or sample)
# =============================================================================
set -eu

# ---- Resolve script dir (so relative defaults work from anywhere) -----------
# CDPATH='' scopes only the `cd` (neutralises a user CDPATH that could redirect it).
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

# ---- Config / defaults ------------------------------------------------------
# Default OUT: enrich.go's feedDir defaults to dirname(SITES_JSON) (=/data in
# the container), and GEOIP_CIDR_FILE is what the loader reads. For local runs we
# stage it under ./data next to this script; mount that as /data (see footer).
OUT=${OUT:-"$SCRIPT_DIR/data/ip-country-ipv4.csv.gz"}
SOURCE=${SOURCE:-auto}
CONSOLE_DB=${CONSOLE_DB:-"$SCRIPT_DIR/../../local/console/data/ip-country-ipv4.csv.gz"}
LICENSE_KEY=${LICENSE_KEY:-}
NO_NETWORK=${NO_NETWORK:-}

OUT_DIR=$(dirname -- "$OUT")
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aerish-geoip.XXXXXX")
# shellcheck disable=SC2064
trap "rm -rf -- \"$TMP_DIR\"" EXIT INT TERM

mkdir -p -- "$OUT_DIR"

log() { printf '%s\n' "[provision-geoip] $*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# have_network: true unless NO_NETWORK=1 and we have a downloader.
downloader=""
if have curl; then
	downloader=curl
elif have wget; then
	downloader=wget
fi
net_ok() {
	[ -z "$NO_NETWORK" ] && [ -n "$downloader" ]
}

# fetch URL DEST  ->  0 on success, non-zero on failure (never aborts the script)
fetch() {
	_url=$1
	_dest=$2
	if [ "$downloader" = curl ]; then
		curl -fsSL --max-time 120 -o "$_dest" "$_url"
	elif [ "$downloader" = wget ]; then
		wget -q -T 120 -O "$_dest" "$_url"
	else
		return 1
	fi
}

# ---- Source (a): reuse the Console's existing dataset -----------------------
# The Console's geoip.js writes/reads the SAME gzipped delta CSV that enrich.go
# loads, so we can copy it VERBATIM (no conversion). We probe a few known paths.
try_console() {
	for _p in \
		"$CONSOLE_DB" \
		"$SCRIPT_DIR/../../local/dashboard/data/ip-country-ipv4.csv.gz" \
		"/data/ip-country-ipv4.csv.gz" \
		"/data/data/ip-country-ipv4.csv.gz"
	do
		if [ -f "$_p" ] && [ -s "$_p" ]; then
			# Sanity: must be gzip (delta CSV) - the loader keys off the magic.
			if head -c 2 -- "$_p" 2>/dev/null | od -An -tx1 2>/dev/null | grep -qi '1f 8b'; then
				cp -- "$_p" "$OUT"
				log "copied Console dataset (gzipped delta CSV, geoip.js format): $_p -> $OUT"
				return 0
			fi
			log "found $_p but it is not gzip; skipping (Console dataset must be *.csv.gz)"
		fi
	done
	return 1
}

# ---- Source (b1): MaxMind GeoLite2-Country-CSV (needs a FREE license key) ----
# Converts the CSV pair (Locations + IPv4 Blocks) into the PLAIN "CIDR,CC" form.
# Requires: LICENSE_KEY (free, https://www.maxmind.com/en/geolite2/signup) + net.
try_maxmind() {
	[ -n "$LICENSE_KEY" ] || { log "maxmind: no LICENSE_KEY set (free key at maxmind.com); skipping"; return 1; }
	net_ok || { log "maxmind: no network/downloader; skipping"; return 1; }
	have unzip || { log "maxmind: 'unzip' not found (needed for the CSV zip); skipping"; return 1; }

	_zip="$TMP_DIR/GeoLite2-Country-CSV.zip"
	_url="https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=$LICENSE_KEY&suffix=zip"
	log "maxmind: downloading GeoLite2-Country-CSV ..."
	fetch "$_url" "$_zip" || { log "maxmind: download failed (bad key / network); skipping"; return 1; }
	( cd "$TMP_DIR" && unzip -qo "$_zip" ) || { log "maxmind: unzip failed; skipping"; return 1; }

	_loc=$(find "$TMP_DIR" -name 'GeoLite2-Country-Locations-en.csv' | head -n1 || true)
	_blk=$(find "$TMP_DIR" -name 'GeoLite2-Country-Blocks-IPv4.csv' | head -n1 || true)
	[ -n "$_loc" ] && [ -n "$_blk" ] || { log "maxmind: expected CSVs missing after unzip; skipping"; return 1; }

	# geoname_id -> ISO alpha-2 (Locations), then Blocks: network,geoname_id -> CIDR,CC.
	# awk is POSIX; the CSVs are simple (no embedded commas in the columns we read:
	# geoname_id, iso_code, network). We take registered_country iso if country iso
	# is empty. Header is skipped via NR>1 per file.
	awk -F, '
		FNR==NR {
			if (FNR>1) { gsub(/"/,"",$5); iso[$1]=$5 }   # Locations: $1=geoname_id, $5=country_iso_code
			next
		}
		FNR>1 {
			net=$1; gid=$2; rgid=$3            # Blocks: network, geoname_id, registered_country_geoname_id
			cc=iso[gid]; if (cc=="") cc=iso[rgid]
			if (net!="" && length(cc)==2) print net "," cc
		}
	' "$_loc" "$_blk" > "$TMP_DIR/plain.csv"

	_n=$(wc -l < "$TMP_DIR/plain.csv" | tr -d ' ')
	[ "${_n:-0}" -gt 0 ] || { log "maxmind: conversion produced 0 ranges; skipping"; return 1; }
	# Emit as a PLAIN file (loader accepts non-gzip = plain CIDR,CC). Keep .csv name
	# but write the plain form; loader detects by content (magic bytes), not name.
	cp -- "$TMP_DIR/plain.csv" "$OUT"
	log "maxmind: wrote $_n plain 'CIDR,CC' ranges -> $OUT"
	return 0
}

# ---- Source (b2): DB-IP ip-to-country-lite CSV (CC BY 4.0, no key; show "IP Geolocation by DB-IP") ----------
# DB-IP publishes a free monthly CSV: lines are  start_ip,end_ip,country_code
# (both IPv4 and IPv6). We keep IPv4 rows and emit "start-end CC" (a form the
# loader's parseRangeToken accepts). Dataset month is derived from today's date.
try_dbip() {
	net_ok || { log "dbip: no network/downloader; skipping"; return 1; }
	have gzip || { log "dbip: 'gzip' not found (needed to gunzip the feed); skipping"; return 1; }

	_month=$(date -u +%Y-%m)
	_gz="$TMP_DIR/dbip.csv.gz"
	_url="https://download.db-ip.com/free/dbip-country-lite-$_month.csv.gz"
	log "dbip: downloading dbip-country-lite-$_month.csv.gz (CC BY 4.0, no key) ..."
	if ! fetch "$_url" "$_gz"; then
		# Month may not be published yet early in the month: try previous month.
		_pm=$(date -u -d 'last month' +%Y-%m 2>/dev/null || true)
		if [ -n "$_pm" ]; then
			_url="https://download.db-ip.com/free/dbip-country-lite-$_pm.csv.gz"
			log "dbip: retrying previous month dbip-country-lite-$_pm.csv.gz ..."
			fetch "$_url" "$_gz" || { log "dbip: download failed; skipping"; return 1; }
		else
			log "dbip: download failed; skipping"
			return 1
		fi
	fi

	# Keep IPv4 rows only (no ':' in the start IP), emit "start-end CC".
	gzip -dc "$_gz" 2>/dev/null | awk -F, '
		$1 !~ /:/ && $1 != "" && length($3)==2 { gsub(/"/,"",$3); print $1 "-" $2 " " $3 }
	' > "$TMP_DIR/plain.csv" || { log "dbip: gunzip/convert failed; skipping"; return 1; }

	_n=$(wc -l < "$TMP_DIR/plain.csv" | tr -d ' ')
	[ "${_n:-0}" -gt 0 ] || { log "dbip: conversion produced 0 IPv4 ranges; skipping"; return 1; }
	cp -- "$TMP_DIR/plain.csv" "$OUT"
	log "dbip: wrote $_n plain 'start-end CC' ranges -> $OUT"
	return 0
}

# ---- Source (c): tiny bundled sample (offline smoke-test) --------------------
# A handful of well-known ranges so geo can be exercised with NO network and NO
# external dataset. Written in the PLAIN "CIDR,CC" form the loader parses. This
# is NOT a real geo dataset - it only lets you prove the geo path end-to-end.
try_sample() {
	# NOTE: enrich.go's plain parser only strips '#' at the START of a line - a
	# trailing "…US  # comment" would make the CC field "US  # COMMENT" and be
	# rejected (len != 2). So EVERY comment goes on its OWN line; data lines are
	# strictly "<CIDR>,<CC>" with nothing after the CC.
	cat > "$OUT" <<-'EOF'
		# Aerish Coraza - tiny SAMPLE ip-country dataset (offline smoke-test only).
		# Plain "<CIDR>,<CC>" form; parsed by enrich.go loadCIDRCountryDB fallback.
		# NOT a real dataset - replace with the Console/MaxMind/DB-IP data for prod.
		# Comments MUST be on their own line (trailing comments break the CC field).
		#
		# Google Public DNS (US)
		8.8.8.0/24,US
		8.8.4.0/24,US
		# Cloudflare (announced US; anycast globally)
		1.1.1.0/24,US
		1.0.0.0/24,US
		# Quad9 (US)
		9.9.9.0/24,US
		# OpenDNS (US)
		208.67.222.0/24,US
		# Indonesia (illustrative allocations)
		114.4.0.0/14,ID
		202.152.0.0/16,ID
		103.6.196.0/22,ID
		# Singapore (illustrative allocations)
		116.206.0.0/16,SG
		165.21.0.0/16,SG
	EOF
	log "wrote tiny SAMPLE dataset (plain CIDR,CC, offline smoke-test) -> $OUT"
	log "NOTE: sample is illustrative ONLY - not accurate geo data. Use console/maxmind/dbip for real use."
	return 0
}

# ---- Orchestrate: try sources in order, honouring SOURCE override -----------
provisioned=""
case "$SOURCE" in
	console) try_console && provisioned=console ;;
	maxmind) try_maxmind && provisioned=maxmind ;;
	dbip)    try_dbip    && provisioned=dbip ;;
	sample)  try_sample  && provisioned=sample ;;
	auto)
		# (a) reuse Console data -> (b) download (maxmind if keyed, else dbip) ->
		# (c) tiny offline sample. Each returns non-zero to fall through.
		if   try_console; then provisioned=console
		elif try_maxmind; then provisioned=maxmind
		elif try_dbip;    then provisioned=dbip
		elif try_sample;  then provisioned=sample
		fi
		;;
	*)
		log "unknown SOURCE='$SOURCE' (want: auto|console|maxmind|dbip|sample)"
		exit 2
		;;
esac

[ -n "$provisioned" ] || { log "ERROR: no source produced a dataset"; exit 1; }
[ -s "$OUT" ] || { log "ERROR: output $OUT is empty"; exit 1; }

# ---- Report: what we did + how to point Coraza at it ------------------------
_bytes=$(wc -c < "$OUT" | tr -d ' ')
log ""
log "DONE. source=$provisioned  file=$OUT  bytes=$_bytes"
log ""
log "Point the Coraza data plane at it via GEOIP_CIDR_FILE (enrich.go reads this):"
log ""
log "  # docker-compose.yml (deployment/dev/coraza):"
log "  environment:"
log "    GEOIP_CIDR_FILE: \"/data/ip-country-ipv4.csv.gz\""
log "  volumes:"
log "    # if you provisioned into ./data next to the compose file:"
log "    - ./data/ip-country-ipv4.csv.gz:/data/ip-country-ipv4.csv.gz:ro"
log "    # OR reuse the live Console volume (which already has this file):"
log "    # - aerish-console-data:/data:ro   # then GEOIP_CIDR_FILE=/data/ip-country-ipv4.csv.gz"
log ""
log "  # or plain env for a local (non-container) run:"
log "  GEOIP_CIDR_FILE=\"$OUT\" ./coraza-waf"
log ""
log "On load enrich.go logs: 'geo: loaded N IPv4 country ranges from <file>'."
log "Reminder: geo accuracy depends on dataset freshness - re-run to refresh."
