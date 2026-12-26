# Aerish WAF - Coraza data-plane spike (multi-stage, static, distroless).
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
RUN --mount=type=cache,target=/root/.cache/go-build \
  CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /coraza-waf .
# Ownership of the log folder: a new named volume takes it over from the image.
RUN mkdir -p /out/var/log/aerish

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /coraza-waf /coraza-waf
COPY --from=build --chown=65532:65532 /out/var/log/aerish /var/log/aerish
# 8080/8443: public data plane (PROXY-protocol fronted). 18081: plain-HTTP health
# listener (serve_aux.go) that docker-compose/HAProxy probe directly, PROXY-free.
EXPOSE 8080 8443 18081
USER nonroot:nonroot
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=6 \
  CMD ["/coraza-waf", "--healthcheck"]
ENTRYPOINT ["/coraza-waf"]
