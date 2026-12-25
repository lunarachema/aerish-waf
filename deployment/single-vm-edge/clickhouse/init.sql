-- Aerish WAF analytics for the single-VM edge (optional "analytics" profile).
-- Auto-run once by clickhouse-server from /docker-entrypoint-initdb.d/ on an
-- empty data volume. Re-running is safe (IF NOT EXISTS everywhere).
--
-- Data flow:
--   WAF  --INSERT-->  ingest.waf_events / ingest.waf_latency   (ENGINE = Null: nothing stored)
--                        |  materialized views sanitize every row
--                        v
--   aerish.waf_events / aerish.waf_latency   <--SELECT--  dashboard (/monitoring)
--
-- The WAF ships every request (allowed ones too) with the raw query string,
-- user agent and matched rule text. The query string can carry login, reset
-- or socket tokens, so the views drop it before anything reaches disk, apply
-- the same path redaction as the local security log (securitylog.go
-- auditPath), and drop matched_data (the dashboard never reads it).
-- Rows expire after 30 days (TTL), like the local JSONL security log.
-- Column names/types of aerish.* are the dashboard's schema contract
-- (deployment/local/clickhouse/init.sql); do not rename them.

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
  event_time      DateTime64(3) DEFAULT now64(3),
  request_id      String,
  tenant_id       String DEFAULT 'demo',
  application_id  String DEFAULT 'demo-app',
  host            String,
  method          LowCardinality(String),
  path            String,
  query           String DEFAULT '',
  client_ip       String,
  client_country  LowCardinality(String) DEFAULT '',
  user_agent      String DEFAULT '',
  action          LowCardinality(String),
  threat          LowCardinality(String) DEFAULT 'none',
  rule_id         String DEFAULT '',
  severity        LowCardinality(String) DEFAULT 'info',
  status_code     UInt16,
  waf_node        LowCardinality(String) DEFAULT 'waf-local',
  origin          String DEFAULT '',
  request_time_ms UInt32 DEFAULT 0,
  waf_time_ms     UInt32 DEFAULT 0,
  matched_data    String DEFAULT ''
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (event_time)
TTL toDateTime(event_time) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

CREATE TABLE IF NOT EXISTS aerish.waf_latency (
  event_time      DateTime64(3) DEFAULT now64(3),
  host            String,
  method          LowCardinality(String) DEFAULT 'GET',
  status_code     UInt16 DEFAULT 0,
  client_ip       String DEFAULT '',
  request_time_ms UInt32 DEFAULT 0,
  waf_time_ms     UInt32 DEFAULT 0
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(event_time)
ORDER BY (event_time)
TTL toDateTime(event_time) + INTERVAL 30 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Per-minute trend (same as the reference schema), kept 90 days.
CREATE MATERIALIZED VIEW IF NOT EXISTS aerish.waf_events_1m
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(ts_minute)
ORDER BY (ts_minute, action, threat)
TTL ts_minute + INTERVAL 90 DAY DELETE
DEFINER = default SQL SECURITY DEFINER
AS SELECT
  toStartOfMinute(event_time) AS ts_minute,
  action,
  threat,
  count() AS events
FROM aerish.waf_events
GROUP BY ts_minute, action, threat;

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
