# Aerish WAF - Console. Node.js without npm packages, so there is nothing to install.

# lego requests certificates (Let's Encrypt and other ACME authorities).
FROM goacme/lego:v5.8.1@sha256:accb133902c2ae89f28a7e953458f0291a1a09e87538b071174be5d43411d50b AS lego

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

# Only the old nginx engine is controlled through Docker. The Coraza engine has its own
# control port, so the product image has no Docker client.
ARG DOCKER_CLI=""
RUN apk add --no-cache openssl ca-certificates tzdata ${DOCKER_CLI:+docker-cli}

COPY --from=lego /lego /usr/local/bin/lego

WORKDIR /app
COPY *.js ./
COPY lib ./lib
COPY i18n ./i18n
COPY data ./data
COPY views ./views
COPY public ./public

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
