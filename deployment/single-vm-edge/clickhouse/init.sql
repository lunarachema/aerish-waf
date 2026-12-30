-- Aerish WAF analytics for one server: ./aerish enable traffic (deployment/server) and the
-- "analytics" profile of the single-VM edge.
-- ClickHouse runs this file at EVERY start (CLICKHOUSE_ALWAYS_RUN_INITDB_SCRIPTS=1), also with
-- the data of an older version. So each statement must be safe to repeat, must not fail when
-- there is nothing left to do (the database would not start), and must not wait for the data.
--
-- Data flow:
--   WAF  --INSERT-->  ingest.waf_events   (ENGINE = Null: nothing stored)
--                        |  a materialized view sanitizes every row
--                        v
--   aerish.waf_events   <--SELECT--  dashboard (/monitoring)
--
-- The response times are in waf_events. Until 0.1.0-rc.1 the WAF sent them a second time, to
-- waf_latency. That table stays for engines of that time and for what they stored; it is
-- empty 30 days after the update.
--
-- The WAF ships every request (allowed ones too) with the raw query string,
-- user agent and matched rule text. The query string can carry login, reset
-- or socket tokens, so the views drop it before anything reaches disk, apply
-- the same path redaction as the local security log (securitylog.go
-- auditPath), and drop matched_data (the dashboard never reads it).
-- Rows expire after 30 days (TTL), like the local JSONL security log.
-- The dashboard relies on the column names and types of aerish.*: do not rename them.

CREATE DATABASE IF NOT EXISTS ingest;
CREATE DATABASE IF NOT EXISTS aerish;

-- ---- Landing tables written by the WAF (no storage) ----------------------
CREATE TABLE IF NOT EXISTS ingest.waf_events (
  event_time      DateTime64(3) DEFAULT now64(3),
  request_id      String,
  tenant_id       String DEFAULT '',
  application_id  String DEFAULT '',
  host            String,
  method          String,
  path            String,
  query           String DEFAULT '',
  client_ip       String,
  client_country  String DEFAULT '',
  user_agent      String DEFAULT '',
  action          String,
  threat          String DEFAULT 'none',
  rule_id         String DEFAULT '',
  severity        String DEFAULT 'info',
  status_code     UInt16,
  waf_node        String DEFAULT '',
  origin          String DEFAULT '',
  request_time_ms UInt32 DEFAULT 0,
  waf_time_ms     UInt32 DEFAULT 0,
  matched_data    String DEFAULT ''
) ENGINE = Null;

CREATE TABLE IF NOT EXISTS ingest.waf_latency (
  event_time      DateTime64(3) DEFAULT now64(3),
  host            String,
  method          String DEFAULT 'GET',
  status_code     UInt16 DEFAULT 0,
  client_ip       String DEFAULT '',
  request_time_ms UInt32 DEFAULT 0,
  waf_time_ms     UInt32 DEFAULT 0
) ENGINE = Null;

-- ---- Stored, sanitized tables read by the dashboard -----------------------
CREATE TABLE IF NOT EXISTS aerish.waf_events (
  event_time      DateTime64(3) DEFAULT now64(3) CODEC(Delta, ZSTD(1)),
  request_id      String CODEC(ZSTD(1)),
  tenant_id       String DEFAULT 'demo',
  application_id  String DEFAULT 'demo-app',
  host            LowCardinality(String) CODEC(ZSTD(1)),
  method          LowCardinality(String),
  path            String CODEC(ZSTD(1)),
  query           String DEFAULT '',
  client_ip       String CODEC(ZSTD(1)),
  client_country  LowCardinality(String) DEFAULT '',
  user_agent      LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
  action          LowCardinality(String),
  threat          LowCardinality(String) DEFAULT 'none',
  rule_id         LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
  severity        LowCardinality(String) DEFAULT 'info',
  status_code     UInt16 CODEC(ZSTD(1)),
  waf_node        LowCardinality(String) DEFAULT 'waf-local',
  origin          LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
  request_time_ms UInt32 DEFAULT 0 CODEC(ZSTD(1)),
  waf_time_ms     UInt32 DEFAULT 0 CODEC(ZSTD(1)),
  matched_data    String DEFAULT ''
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (event_time)
TTL toDateTime(event_time) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1, non_replicated_deduplication_window = 1000;

CREATE TABLE IF NOT EXISTS aerish.waf_latency (
  event_time      DateTime64(3) DEFAULT now64(3) CODEC(Delta, ZSTD(1)),
  host            LowCardinality(String) CODEC(ZSTD(1)),
  method          LowCardinality(String) DEFAULT 'GET',
  status_code     UInt16 DEFAULT 0 CODEC(ZSTD(1)),
  client_ip       String DEFAULT '' CODEC(ZSTD(1)),
  request_time_ms UInt32 DEFAULT 0 CODEC(ZSTD(1)),
  waf_time_ms     UInt32 DEFAULT 0 CODEC(ZSTD(1))
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (event_time)
TTL toDateTime(event_time) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Databases of 0.1.0-rc.1 and before also have aerish.waf_events_1m, attacks for each minute. No
-- part of Aerish reads it, so new ones do without. Where it exists it stays: it has 90 days,
-- waf_events has 30, and it costs next to nothing (3 MB). To remove it: DROP TABLE aerish.waf_events_1m;

-- ---- Sanitizing views: ingest.* -> aerish.* ------------------------------
-- All views run as their definer (SQL SECURITY DEFINER), so the WAF user only
-- needs INSERT on ingest.* and can read nothing back.
-- Path redaction mirrors securitylog.go auditPath:
--   * the segment after token/secret/password/apikey/api-key -> [redacted]
--   * any segment of 24+ hex chars or 32+ [A-Za-z0-9_-] chars -> [redacted]
-- The long-segment pattern is applied twice so two adjacent long segments
-- (which share the separating slash) are both caught.
CREATE MATERIALIZED VIEW IF NOT EXISTS ingest.waf_events_sanitize TO aerish.waf_events
DEFINER = default SQL SECURITY DEFINER AS
SELECT
  event_time,
  request_id,
  tenant_id,
  application_id,
  left(host, 253) AS host,
  left(method, 16) AS method,
  left(
    replaceRegexpAll(
      replaceRegexpAll(
        replaceRegexpAll(
          if(path = '', '/', path),
          '(?i)/(token|secret|password|apikey|api-key)/[^/]+', '/\\1/[redacted]'),
        '/(?:[a-fA-F0-9]{24,}|[A-Za-z0-9_-]{32,})(/|$)', '/[redacted]\\1'),
      '/(?:[a-fA-F0-9]{24,}|[A-Za-z0-9_-]{32,})(/|$)', '/[redacted]\\1'),
    1024) AS path,
  '' AS query,
  client_ip,
  client_country,
  left(user_agent, 512) AS user_agent,
  action,
  threat,
  rule_id,
  severity,
  status_code,
  waf_node,
  origin,
  request_time_ms,
  waf_time_ms,
  '' AS matched_data
FROM ingest.waf_events;

CREATE MATERIALIZED VIEW IF NOT EXISTS ingest.waf_latency_store TO aerish.waf_latency
DEFINER = default SQL SECURITY DEFINER AS
SELECT event_time, left(host, 253) AS host, left(method, 16) AS method,
       status_code, client_ip, request_time_ms, waf_time_ms
FROM ingest.waf_latency;

-- ---- Tables of an older version ------------------------------------------
-- The same types and codecs as above: a request takes a third of the space. On a new
-- table this does nothing. On an old one the four columns that become LowCardinality are
-- written anew in the background (20 million rows: 10 seconds of two processors); alter_sync = 0
-- does not wait for that, and questions are answered meanwhile. The other columns of old days
-- stay as they are until they expire.
ALTER TABLE aerish.waf_events
  MODIFY COLUMN IF EXISTS event_time      CODEC(Delta, ZSTD(1)),
  MODIFY COLUMN IF EXISTS request_id      CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS host            LowCardinality(String) CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS path            CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS client_ip       CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS user_agent      LowCardinality(String) CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS rule_id         LowCardinality(String) CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS status_code     CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS origin          LowCardinality(String) CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS request_time_ms CODEC(ZSTD(1)),
  MODIFY COLUMN IF EXISTS waf_time_ms     CODEC(ZSTD(1))
SETTINGS alter_sync = 0;
-- The WAF sends a batch again when it got no answer. ClickHouse remembers the last 1,000, so
-- that those rows count once.
ALTER TABLE aerish.waf_events MODIFY SETTING non_replicated_deduplication_window = 1000;
