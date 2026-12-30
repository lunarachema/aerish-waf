# Aerish WAF engine: one static program on an image without a shell. It serves the visitors, on one server
# (deployment/server) and with the same sources in Kubernetes (deployment/kubernetes/Dockerfile).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Copy ALL Go sources (main.go + policy.go + events.go + any future files), not just
# main.go - the build is split across files now.
COPY *.go ./
COPY crs ./crs
ARG TARGETARCH
# On 2 CPU the compiler takes 1 GB of memory. GOFLAGS=-p=1 and GOGC=50 make that 0.6 GB, for a few
# seconds more. What it compiled is kept, so a build after a small change takes seconds.
ARG GOFLAGS
ARG GOGC
# The number that --version, /status and /metrics show. Empty: "dev", or what AERISH_VERSION says at the start.
ARG VERSION
RUN --mount=type=cache,target=/root/.cache/go-build \
  CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w${VERSION:+ -X main.version=$VERSION}" -o /coraza-waf .
# Ownership of the log folder: a new named volume takes it over from the image.
RUN mkdir -p /out/var/log/aerish
COPY licences.sh ./
RUN ./licences.sh /out/licenses /coraza-waf && cp crs/rules/LICENSE /out/licenses/owasp-crs.txt && \
    printf '%s\n' 'The licence texts of what is inside the program, by module and version.' \
      'The packages of Debian: /usr/share/doc/*/copyright and /usr/share/common-licenses.' > /out/licenses/README.txt

# publish-images.sh and the release put LICENSE and the texts that cannot be found inside the image here
# (--build-context notices=FOLDER). Without that the stage is empty.
FROM scratch AS notices

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /coraza-waf /coraza-waf
COPY --from=build --chown=65532:65532 /out/var/log/aerish /var/log/aerish
COPY --from=build /out/licenses /licenses
COPY --from=notices / /licenses/
ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.title="Aerish WAF engine" \
      org.opencontainers.image.description="Reverse proxy with the Coraza web application firewall and the OWASP Core Rule Set" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION:-local}" \
      org.opencontainers.image.revision="${REVISION:-unknown}"
# 8080/8443: public data plane (PROXY-protocol fronted). 18081: plain-HTTP health
# listener (serve_aux.go) that docker-compose/HAProxy probe directly, PROXY-free.
EXPOSE 8080 8443 18081
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=6 \
  CMD ["/coraza-waf", "--healthcheck"]
ENTRYPOINT ["/coraza-waf"]
