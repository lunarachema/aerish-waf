# Aerish WAF - traffic data service (JSON only; the pages live in the Console).
# Zero-dependency Node.js, so the build needs no network.
# publish-images.sh and the release put LICENSE and the texts that cannot be found inside the image here
# (--build-context notices=FOLDER). Without that the stage is empty.
FROM scratch AS notices

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

# What comes from Alpine, with licence, project and the commit of its recipe. Alpine ships no licence texts.
RUN mkdir -p /licenses && awk '/^[PVLUc]:/ { v[substr($0, 1, 1)] = substr($0, 3) } \
      /^$/ && v["P"] { print v["P"] " " v["V"] " | " v["L"] " | " v["U"] " | aports " v["c"]; v["P"] = "" }' \
      /lib/apk/db/installed > /licenses/alpine-packages.txt && \
    echo "Node.js $(node --version) | MIT and others | https://github.com/nodejs/node/blob/$(node --version)/LICENSE" > /licenses/node.txt

WORKDIR /app
COPY server.js stats.js clickhouse.js geoip.js geo6.js ua.js ./
COPY data ./data
RUN [ ! -f data/ATTRIBUTION.txt ] || cp data/ATTRIBUTION.txt /licenses/ip-country.txt
COPY --from=notices / /licenses/

ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.title="Aerish WAF traffic data" \
      org.opencontainers.image.description="Reads the numbers for the charts of the Console from ClickHouse" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION:-local}" \
      org.opencontainers.image.revision="${REVISION:-unknown}"

ENV NODE_ENV=production \
    CLICKHOUSE_URL=http://clickhouse:8123 \
    CLICKHOUSE_DB=aerish

USER node
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/healthz').then((r)=>process.exit(r.ok?0:1),()=>process.exit(1))"]

CMD ["node", "server.js"]
