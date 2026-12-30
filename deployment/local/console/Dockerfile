# Aerish WAF - Console. Node.js without npm packages, so there is nothing to install.

# lego requests certificates (Let's Encrypt and other ACME authorities).
FROM goacme/lego:v5.8.1@sha256:accb133902c2ae89f28a7e953458f0291a1a09e87538b071174be5d43411d50b AS lego

# publish-images.sh and the release put LICENSE and the texts that cannot be found inside the image here
# (--build-context notices=FOLDER). Without that the stage is empty.
FROM scratch AS notices

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

# Only the old nginx engine is controlled through Docker. The Coraza engine has its own
# control port, so the product image has no Docker client.
ARG DOCKER_CLI=""
RUN apk add --no-cache openssl ca-certificates tzdata ${DOCKER_CLI:+docker-cli}

COPY --from=lego /lego /usr/local/bin/lego

# What comes from Alpine, with licence, project and the commit of its recipe. Alpine ships no licence texts.
RUN mkdir -p /licenses && awk '/^[PVLUc]:/ { v[substr($0, 1, 1)] = substr($0, 3) } \
      /^$/ && v["P"] { print v["P"] " " v["V"] " | " v["L"] " | " v["U"] " | aports " v["c"]; v["P"] = "" }' \
      /lib/apk/db/installed > /licenses/alpine-packages.txt && \
    echo "Node.js $(node --version) | MIT and others | https://github.com/nodejs/node/blob/$(node --version)/LICENSE" > /licenses/node.txt && \
    echo "$(lego --version) | MIT | https://github.com/go-acme/lego. What is inside: go version -m /usr/local/bin/lego" > /licenses/lego.txt

WORKDIR /app
COPY *.js ./
COPY lib ./lib
COPY i18n ./i18n
COPY data ./data
COPY views ./views
COPY public ./public

# The number the pages show. Empty: "dev", or what AERISH_VERSION says at the start.
ARG VERSION
RUN [ -z "$VERSION" ] || echo "$VERSION" > VERSION
RUN cp lib/vendor/js-yaml.LICENSE /licenses/js-yaml.txt && cp public/cx/fonts/OFL.txt /licenses/inter-font.txt && \
    cp public/cx/icons/LICENSE.txt /licenses/lucide-icons.txt && cp data/ATTRIBUTION.txt /licenses/ip-country.txt
COPY --from=notices / /licenses/

ARG REVISION
LABEL org.opencontainers.image.title="Aerish WAF Console" \
      org.opencontainers.image.description="Pages to manage sites, rules, certificates and events of Aerish WAF" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION:-local}" \
      org.opencontainers.image.revision="${REVISION:-unknown}"

ENV NODE_ENV=production \
    PORT=4000 \
    SITES_DIR=/etc/aerish/sites \
    CERTS_DIR=/etc/aerish/certs \
    MODSEC_DIR=/etc/aerish/modsec \
    ACME_DIR=/etc/aerish/acme \
    STORE=/data/sites.json

EXPOSE 4000

# No shell and no wget: a check that times out must not leave processes behind.
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:4000/healthz').then((r)=>process.exit(r.ok?0:1),()=>process.exit(1))"]

CMD ["node", "server.js"]
