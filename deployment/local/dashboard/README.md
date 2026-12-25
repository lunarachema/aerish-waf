# Traffic data service

Answers the questions of the Console page **Traffic** (`/monitoring`) and the wall screen
(`/monitoring/tv`) from ClickHouse. JSON only, read only, no sign-in of its own: never
publish its port. The Console passes on `/monitoring/api/stats` and `/monitoring/api/events`
after checking the session.

| Address | Answer |
| --- | --- |
| `GET /api/stats?range=&host=` | totals, chart, threats, sites, countries, response times |
| `GET /api/events?range=&host=&action=&q=&limit=` | newest requests |
| `GET /healthz` | the service runs |
| `GET /readyz` | ClickHouse answers too |

| Setting | Meaning |
| --- | --- |
| `CLICKHOUSE_URL` | for example `http://clickhouse:8123` |
| `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` | a user that may only read; any characters |
| `CLICKHOUSE_DB` | default `aerish` |
| `PORT` | default `3000` |

At most four queries run at once and each is stopped after 10 seconds, so an open wall
screen cannot slow the database down. Schema: `../clickhouse/init.sql`. It keeps 30 days and
stores no query strings, bodies or cookies. A database from before that schema:
run `../clickhouse/tidy-older-data.sql` once.

```bash
node --test test/*.test.js
```
