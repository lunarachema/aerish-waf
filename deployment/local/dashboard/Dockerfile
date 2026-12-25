# Aerish WAF - traffic data service (JSON only; the pages live in the Console).
# Zero-dependency Node.js, so the build needs no network.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

WORKDIR /app
COPY server.js stats.js clickhouse.js geoip.js geo6.js ua.js ./
COPY data ./data

ENV NODE_ENV=production \
    CLICKHOUSE_URL=http://clickhouse:8123 \
    CLICKHOUSE_DB=aerish

USER node
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/healthz').then((r)=>process.exit(r.ok?0:1),()=>process.exit(1))"]

CMD ["node", "server.js"]
